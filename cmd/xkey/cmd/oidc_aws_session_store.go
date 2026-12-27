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

package cmd

// The AWS DPoP session store (go-xkms#1325): the refresh token and DPoP
// signing private key "xkey oidc aws" persists between invocations so its
// auto-refresh loop and background worker can obtain fresh AWS credentials
// without a fresh interactive login. It was, until this change, always an
// unencrypted 0600 file at --session-store -- the one xkey secret store that
// never moved behind the barrier-first decision every other one already
// makes (openOATHStore/oath.go, openOIDCTokenStore/oidc_token_store.go,
// resolveSecretStoreBackend/barrier_store.go). This file closes that gap: an
// initialized barrier encrypts the session; without one, the CLI falls back
// to the historical plain file with the one standard "unencrypted at rest"
// warning, exactly like every other store resolveSecretStoreBackend backs.
//
// There is no migration from the pre-#1325 ~/.xkey/aws-session.json format:
// this is pre-release alpha, so a file in that shape is simply not read by
// this store, and the operator runs `xkey oidc aws` again.

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// ErrAWSSessionStoreFailed indicates the AWS session store could not be
// opened or accessed: a barrier that is initialized but could not be
// unsealed, or a plain-file backend that could not be created.
var ErrAWSSessionStoreFailed = errors.New("aws: failed to access session store")

// ErrAWSSessionKeyMaterial indicates a session whose key fields do not fit its
// key kind: a hardware DPoP key with a private key or without a reference to the
// key, or a software key with a reference or a thumbprint. Such a session is not
// stored.
var ErrAWSSessionKeyMaterial = errors.New("aws: a session with a hardware DPoP key must hold a key reference and no private key, and one with a software key neither a key reference nor a thumbprint")

// ErrAWSSessionBarrierInitialized indicates that a barrier was initialized
// after the plain session store was opened. The session is not written outside
// the barrier; a refresh that is started again opens the store behind it.
var ErrAWSSessionBarrierInitialized = errors.New("aws: a barrier was initialized after the session store was opened, so the session was not saved; stop the refresh and start it again")

// awsSessionStoreKey is the storage key holding the CLI's single active AWS
// DPoP session, prefixed distinctly from every other store sharing the same
// barrier-backed namespace (xkey oath uses "oath/"; the OIDC RP token store
// uses "oidc/tokens.json"; see barrier_store.go and oidc_token_store.go).
const awsSessionStoreKey = "oidc/aws-session.json"

// awsCLISessionStore persists the CLI's single active AWS DPoP session
// through a xkms.StorageBackend: barrier-encrypted when a barrier is
// initialized (openAWSSessionStore), or the historical unencrypted file
// otherwise. It reduces to Put/Get on a xkms.StorageBackend, exactly like
// xkey/pkg/oath's BackendStore/FileStore and this CLI's own
// oidcCLITokenStore -- there is one storage primitive in this CLI, not a
// second one invented for the AWS session.
type awsCLISessionStore struct {
	backend xkms.StorageBackend
	key     string

	// dir is the directory the store is rooted at; it holds the lock file.
	dir string

	// noBarrierAtOpen says that the store is a plain file only because dir had
	// no barrier when it was opened. It is false for a store the operator named.
	noBarrierAtOpen bool
}

// awsSessionLockName is the lock file in the directory of the session store.
// It is made only after the store is opened: the storage engine refuses a
// non-empty directory it did not write.
const awsSessionLockName = "aws-session.lock"

// awsSessionFileLock takes the file lock; a test replaces it to make it fail.
var awsSessionFileLock = lockFileExclusive

// platformLocksFiles reports whether lockFileExclusive has a real lock on
// goos. It names the systems outside Go's "unix" build constraint.
func platformLocksFiles(goos string) bool {
	switch goos {
	case "windows", "plan9", "js", "wasip1":
		return false
	default:
		return true
	}
}

// lock blocks until this caller holds the exclusive lock on the stored session
// and returns the function that releases it. Everything that changes the
// stored session holds it, and only for the store access: never during a
// network request.
//
// On a platform where lockFileExclusive has no real lock, the access goes on
// without one, so there a login or a removal during a save can be lost.
func (s *awsCLISessionStore) lock() (func(), error) {
	f, err := os.OpenFile(filepath.Join(s.dir, awsSessionLockName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrAWSSessionStoreFailed, Cause: err}
	}
	if err := awsSessionFileLock(f); err != nil && platformLocksFiles(runtime.GOOS) {
		return nil, &SentinelCauseError{Sentinel: ErrAWSSessionStoreFailed, Cause: errors.Join(err, f.Close())}
	}
	return func() {
		_ = unlockFile(f)
		_ = f.Close()
	}, nil
}

// checkBarrier returns ErrAWSSessionBarrierInitialized when the store was
// opened as a plain file for want of a barrier and there is one now.
func (s *awsCLISessionStore) checkBarrier() error {
	if s.noBarrierAtOpen && barrierRootKeyExists(s.dir) {
		return ErrAWSSessionBarrierInitialized
	}
	return nil
}

// Save persists session under the store's lock, overwriting whatever was
// stored before. It refuses, leaving the stored session as it is, a session of
// an unknown key kind, one that breaks ErrAWSSessionKeyMaterial's rule,
// and any session once checkBarrier fails.
func (s *awsCLISessionStore) Save(session AWSStoredSession) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.checkBarrier(); err != nil {
		return err
	}
	return s.put(session)
}

// ReplaceRefreshToken puts refreshToken into the stored session when the token
// that session holds is one of replaceable, all under the store's lock. Any
// other session, and an empty store, is left as it is without an error.
func (s *awsCLISessionStore) ReplaceRefreshToken(replaceable []string, refreshToken string) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	// Before the load: behind a barrier the stored session is not readable here.
	if err := s.checkBarrier(); err != nil {
		return err
	}
	session, err := s.Load()
	if errors.Is(err, xkms.ErrStorageNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !slices.Contains(replaceable, session.RefreshToken) {
		return nil
	}
	session.RefreshToken = refreshToken
	return s.put(*session)
}

// put checks and writes session; the caller holds the lock.
func (s *awsCLISessionStore) put(session AWSStoredSession) error {
	kind, err := aws.ParseKeyKind(session.DPoPKeyKind)
	if err != nil {
		return err
	}
	wrongKey := session.DPoPKeyPEM != "" || session.DPoPKeyRef == ""
	if kind == aws.KeyKindSoftware {
		wrongKey = session.DPoPKeyRef != "" || session.DPoPKeyThumbprint != ""
	}
	if wrongKey {
		return ErrAWSSessionKeyMaterial
	}

	data, err := json.Marshal(session)
	if err != nil {
		return err
	}
	return s.backend.Put(context.Background(), s.key, data)
}

// Load retrieves the stored session. Returns xkms.ErrStorageNotFound when
// nothing is stored; the caller decides how to report that (a fresh login
// versus a background worker that expected an existing session).
func (s *awsCLISessionStore) Load() (*AWSStoredSession, error) {
	data, err := s.backend.Get(context.Background(), s.key)
	if err != nil {
		return nil, err
	}

	var session AWSStoredSession
	if err := json.Unmarshal(data, &session); err != nil {
		return nil, err
	}
	return &session, nil
}

// openAWSSessionStore opens the CLI's AWS DPoP session store: barrier-backed
// when a barrier is initialized in the xkey data directory
// (resolveSecretStoreBackend, barrier_store.go -- the same decision `xkey
// oath` and `xkey oidc` make), or a plain xkms.StorageBackend file
// otherwise, with the one standard "unencrypted at rest" warning
// resolveSecretStoreBackend already logs.
//
// explicitPath, when non-empty, is a store directory the caller has already
// determined the operator explicitly asked for (an --session-store flag
// actually set on the command, or a provider's saved AWSSessionStore
// configuration) -- an unencrypted go-qrdb file store rooted there, matching
// how `xkey oath`'s --store override and `xkey oidc`'s --token-store override
// bypass barrier auto-detection entirely: the operator asked for a specific
// store, so the barrier decision does not apply. An empty explicitPath uses
// the barrier-or-fallback decision above, rooted at the shared xkey data
// directory.
func openAWSSessionStore(cmd *cobra.Command, explicitPath string) (*awsCLISessionStore, error) {
	if explicitPath != "" {
		dir := expandPath(explicitPath)
		backend, err := xkms.NewFileStorageBackend(dir)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: ErrAWSSessionStoreFailed, Cause: err}
		}
		return &awsCLISessionStore{backend: backend, key: awsSessionStoreKey, dir: dir}, nil
	}

	dataDir, err := resolveDataDir("")
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrAWSSessionStoreFailed, Cause: err}
	}

	backend, opened, err := resolveSecretStoreBackend(cmd, dataDir, "AWS session", slog.Default())
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrAWSSessionStoreFailed, Cause: err}
	}
	if !opened {
		backend, err = xkms.NewFileStorageBackend(dataDir)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: ErrAWSSessionStoreFailed, Cause: err}
		}
	}

	return &awsCLISessionStore{backend: backend, key: awsSessionStoreKey, dir: dataDir, noBarrierAtOpen: !opened}, nil
}

// storeAWSSession is a convenience wrapper around openAWSSessionStore + Save.
func storeAWSSession(cmd *cobra.Command, explicitPath string, session AWSStoredSession) error {
	store, err := openAWSSessionStore(cmd, explicitPath)
	if err != nil {
		return err
	}
	return store.Save(session)
}

// loadAWSSession is a convenience wrapper around openAWSSessionStore + Load.
func loadAWSSession(cmd *cobra.Command, explicitPath string) (*AWSStoredSession, error) {
	store, err := openAWSSessionStore(cmd, explicitPath)
	if err != nil {
		return nil, err
	}
	return store.Load()
}
