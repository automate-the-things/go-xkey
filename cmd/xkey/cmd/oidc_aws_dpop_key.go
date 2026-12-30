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

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

var (
	// ErrAWSKeyHolderNotSupported indicates that this build of xkey cannot
	// reach DPoP keys of the kind that was asked for.
	ErrAWSKeyHolderNotSupported = errors.New("aws: this build has no support for this kind of DPoP key")

	// ErrAWSSessionKeyMismatch indicates that the key found by a session's
	// reference is not the key the session was made with.
	ErrAWSSessionKeyMismatch = errors.New("aws: the DPoP key is not the one the session was made with")

	// ErrAWSHardwareSessionNotStored indicates a login with a hardware key
	// whose session cannot be stored. The key is of no use without it.
	ErrAWSHardwareSessionNotStored = errors.New("aws: login failed, the session of the hardware DPoP key cannot be stored; --session-store names another directory for it")
)

// awsDPoPKeyFlag names the flag that chooses what holds the DPoP key.
const awsDPoPKeyFlag = "dpop-key"

// registerAWSDPoPKeyFlag adds --dpop-key to flags.
func registerAWSDPoPKeyFlag(flags *pflag.FlagSet) {
	flags.String(awsDPoPKeyFlag, string(aws.KeyKindSoftware), "What holds the DPoP key of the AWS login: software, tpm or phone (phone is not available yet)")
}

// awsDPoPKeyFromFlag returns the kind --dpop-key names. A command without the
// flag uses a software key.
func awsDPoPKeyFromFlag(cmd *cobra.Command) (aws.KeyKind, error) {
	if cmd.Flags().Lookup(awsDPoPKeyFlag) == nil {
		return aws.KeyKindSoftware, nil
	}
	value, err := cmd.Flags().GetString(awsDPoPKeyFlag)
	if err != nil {
		return "", err
	}
	return awsDPoPKeySetting(value)
}

// awsDPoPKeySetting returns the kind that a flag or a saved provider names. It
// refuses an unknown kind and one that this build cannot use.
func awsDPoPKeySetting(value string) (aws.KeyKind, error) {
	kind, err := aws.ParseKeyKind(value)
	if err != nil {
		return "", err
	}
	if kind == aws.KeyKindPhone {
		return "", &aws.KeyUnavailableError{Kind: kind, Cause: ErrAWSKeyHolderNotSupported}
	}
	return kind, nil
}

// savedAWSDPoPKey returns the form of kind in a saved provider, where the
// default is left out.
func savedAWSDPoPKey(kind aws.KeyKind) string {
	if kind == aws.KeyKindSoftware {
		return ""
	}
	return string(kind)
}

// awsLoginKey is what holds the key of one login, until a stored session holds
// the key's name. A software login has neither a holder nor keys.
type awsLoginKey struct {
	holder   aws.KeyHolder
	keys     *awsTPMKeys
	warnings io.Writer
}

// newAWSLoginKey prepares a login with a key of the given kind. It first
// deletes the keys that earlier logins left without a session.
func newAWSLoginKey(cmd *cobra.Command, kind aws.KeyKind) (*awsLoginKey, error) {
	login := &awsLoginKey{warnings: cmd.ErrOrStderr()}
	if kind != aws.KeyKindTPM {
		deleteAbandonedAWSTPMKeys(commandContext(cmd), login.warnings)
		var err error
		login.holder, err = awsKeyHolder(cmd, kind)
		return login, err
	}
	keys, err := newAWSTPMKeys()
	if err != nil {
		return nil, err
	}
	keys.deleteAbandoned(commandContext(cmd), login.warnings)
	login.keys, login.holder = keys, aws.NewTPMKeyHolder(keys)
	return login, nil
}

// deleteAbandonedAWSTPMKeys deletes the TPM keys that earlier logins left, for
// a login whose own key is not in the TPM. It makes no data directory, moves no
// login store, opens the TPM only for a note that is due, and reports a failure
// as a warning.
func deleteAbandonedAWSTPMKeys(ctx context.Context, warnings io.Writer) {
	dataDir, err := findDataDir("")
	switch {
	case errors.Is(err, xhome.ErrHomeNotResolved):
		return // No login has left a note yet.
	case err != nil:
		_, _ = fmt.Fprintf(warnings, "Warning: failed to look for DPoP keys of unfinished logins: %v\n", err)
		return
	}
	awsTPMKeysIn(dataDir).deleteAbandoned(ctx, warnings)
}

// isHardware reports whether the login's key is held by hardware.
func (l *awsLoginKey) isHardware() bool { return l.holder != nil }

// close deletes the login's key unless save stored its session.
func (l *awsLoginKey) close() {
	if l.keys != nil {
		l.keys.discardUnsaved(context.Background(), l.warnings)
	}
}

// save stores session, and then deletes the TPM key of the session it replaced.
func (l *awsLoginKey) save(store *awsCLISessionStore, session AWSStoredSession) error {
	// A session that cannot be read names no key that could be deleted.
	replaced, loadErr := store.Load()
	if l.keys != nil && l.keys.unsaved != "" {
		// The note goes first. Should this process end before the session is
		// stored, a key is left over, but no stored session loses its key.
		if err := l.keys.forgetLogin(l.keys.unsaved); err != nil {
			return err
		}
	}
	if err := store.Save(session); err != nil {
		if l.keys != nil && l.keys.unsaved != "" {
			// No session holds the key now. The note names it again, in case
			// close cannot delete it.
			err = errors.Join(err, l.keys.recordLogin(l.keys.unsaved))
		}
		return err
	}
	if l.keys != nil {
		l.keys.unsaved = ""
	}
	if loadErr == nil && replaced.DPoPKeyRef != session.DPoPKeyRef {
		l.deleteReplaced(replaced)
	}
	return nil
}

// deleteReplaced deletes the TPM key of a session that is no longer stored. A
// failure does not fail the login that replaced the session.
func (l *awsLoginKey) deleteReplaced(replaced *AWSStoredSession) {
	if replaced.DPoPKeyKind != string(aws.KeyKindTPM) || !aws.IsTPMKeyName(replaced.DPoPKeyRef) {
		return
	}
	keys := l.keys
	if keys == nil {
		var err error
		if keys, err = newAWSTPMKeys(); err != nil {
			_, _ = fmt.Fprintf(l.warnings, "Warning: failed to delete the DPoP key %s from the TPM: %v\n", replaced.DPoPKeyRef, err)
			return
		}
	}
	keys.deleteRetiredKey(context.Background(), replaced.DPoPKeyRef, l.warnings)
}

// awsNewProofKeyClient is awsNewClient for a key held by hardware. Only tests
// replace it.
var awsNewProofKeyClient = aws.NewClientWithProofKey

// newAWSRefreshClient makes the client that refreshes AWS credentials with key.
func newAWSRefreshClient(config *aws.ClientConfig, key aws.ProofKey) (*aws.Client, error) {
	if software, ok := key.(*oidc.DPoPKey); ok {
		return awsNewClient(config, software)
	}
	return awsNewProofKeyClient(config, key)
}

// awsKeyHolder returns the holder of keys of the given kind. A software key
// has no holder: the session itself carries it.
func awsKeyHolder(_ *cobra.Command, kind aws.KeyKind) (aws.KeyHolder, error) {
	switch kind {
	case aws.KeyKindSoftware:
		return nil, nil
	case aws.KeyKindTPM:
		keys, err := newAWSTPMKeys()
		if err != nil {
			return nil, err
		}
		return aws.NewTPMKeyHolder(keys), nil
	case aws.KeyKindPhone:
		return nil, &aws.KeyUnavailableError{Kind: kind, Cause: ErrAWSKeyHolderNotSupported}
	default:
		_, err := aws.ParseKeyKind(string(kind))
		return nil, err
	}
}

// awsLoginProofKey returns the key that signs the refreshes of a login. A
// software login may name its key in DPoPKey only.
func awsLoginProofKey(result *aws.LoginResult) (aws.ProofKey, error) {
	software, isSoftware := result.Key.(*oidc.DPoPKey)
	if result.Key != nil && (!isSoftware || software != nil) {
		return result.Key, nil
	}
	if !isSoftwareAWSLogin(result) {
		return nil, &aws.KeyUnavailableError{Kind: result.KeyKind, Cause: aws.ErrMissingDPoPKey}
	}
	return awsLoginSoftwareKey(result)
}

// isSoftwareAWSLogin reports whether a login used a software key. A result that
// names no kind did.
func isSoftwareAWSLogin(result *aws.LoginResult) bool {
	return result.KeyKind == "" || result.KeyKind == aws.KeyKindSoftware
}

// awsLoginSoftwareKey returns the software key of a login.
func awsLoginSoftwareKey(result *aws.LoginResult) (*oidc.DPoPKey, error) {
	if result.DPoPKey == nil {
		return nil, &SentinelCauseError{Sentinel: ErrAWSDPoPKeySerializationFailed, Cause: aws.ErrMissingDPoPKey}
	}
	return result.DPoPKey, nil
}

// setAWSSessionKey records the key of a login in session: the private key of a
// software key, and only the kind, reference and thumbprint of any other.
func setAWSSessionKey(session *AWSStoredSession, result *aws.LoginResult) error {
	if !isSoftwareAWSLogin(result) {
		session.DPoPKeyKind = string(result.KeyKind)
		session.DPoPKeyRef = result.KeyRef
		session.DPoPKeyThumbprint = result.KeyThumbprint
		return nil
	}

	key, err := awsLoginSoftwareKey(result)
	if err != nil {
		return err
	}
	keyPEM, err := key.SerializePrivateKey()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrAWSDPoPKeySerializationFailed, Cause: err}
	}
	session.DPoPKeyPEM = keyPEM
	return nil
}

// awsSessionProofKey returns the key session was made with. A session that
// names no kind was saved with a software key. The key of a hardware session
// comes from its holder or not at all.
func awsSessionProofKey(cmd *cobra.Command, session *AWSStoredSession) (aws.ProofKey, error) {
	kind, err := aws.ParseKeyKind(session.DPoPKeyKind)
	if err != nil {
		return nil, err
	}
	if kind == aws.KeyKindSoftware {
		key, err := oidc.DeserializeDPoPKey(session.DPoPKeyPEM)
		if err != nil {
			return nil, err
		}
		return key, nil
	}

	holder, err := awsKeyHolder(cmd, kind)
	if err != nil {
		return nil, err
	}
	return awsHeldSessionKey(commandContext(cmd), holder, session)
}

// awsHeldSessionKey returns the key holder finds by session's reference, and
// refuses one whose thumbprint is not the session's.
func awsHeldSessionKey(ctx context.Context, holder aws.KeyHolder, session *AWSStoredSession) (aws.ProofKey, error) {
	held, err := holder.RefreshKey(ctx, session.DPoPKeyRef)
	if err != nil {
		return nil, err
	}
	if held == nil || held.Key == nil {
		return nil, &aws.KeyUnavailableError{Kind: holder.Kind(), Cause: aws.ErrMissingDPoPKey}
	}
	thumbprint, err := aws.Thumbprint(held.PublicKey)
	if err != nil {
		return nil, &aws.KeyUnavailableError{Kind: holder.Kind(), Cause: err}
	}
	if thumbprint != session.DPoPKeyThumbprint {
		return nil, &aws.KeyUnavailableError{Kind: holder.Kind(), Cause: ErrAWSSessionKeyMismatch}
	}
	return held.Key, nil
}
