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

	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

var (
	// ErrAWSKeyHolderNotSupported indicates that this build of xkey cannot
	// reach DPoP keys of the kind that was asked for.
	ErrAWSKeyHolderNotSupported = errors.New("aws: this build has no support for this kind of DPoP key")

	// ErrAWSSessionKeyMismatch indicates that the key found by a session's
	// reference is not the key the session was made with.
	ErrAWSSessionKeyMismatch = errors.New("aws: the DPoP key is not the one the session was made with")
)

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
	case aws.KeyKindTPM, aws.KeyKindPhone:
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
