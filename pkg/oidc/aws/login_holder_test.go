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

package aws

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
)

// opaqueKey hides the type of the key it signs with, as a key in hardware
// does: only its proofs can be had from it.
type opaqueKey struct {
	ProofKey
}

// pointerKey is a signer other than *oidc.DPoPKey whose method has a pointer
// receiver. A nil *pointerKey panics when it signs.
type pointerKey struct {
	key ProofKey
}

func (k *pointerKey) GenerateProof(opts *oidc.DPoPProofOptions) (string, error) {
	return k.key.GenerateProof(opts)
}

// funcKey is a signer that is a function. A nil funcKey panics when it signs.
type funcKey func(opts *oidc.DPoPProofOptions) (string, error)

func (k funcKey) GenerateProof(opts *oidc.DPoPProofOptions) (string, error) { return k(opts) }

// mapHolder is a KeyHolder whose methods work on its nil value too: it finds
// no key in the map and makes a software key.
type mapHolder map[string]*oidc.DPoPKey

func (h mapHolder) Kind() KeyKind { return KeyKindSoftware }

func (h mapHolder) LoginKey(ctx context.Context) (*HeldKey, string, error) {
	held, err := h.RefreshKey(ctx, "")
	return held, "", err
}

func (h mapHolder) RefreshKey(_ context.Context, ref string) (*HeldKey, error) {
	key := h[ref]
	if key == nil {
		var err error
		if key, err = oidc.GenerateDPoPKey(); err != nil {
			return nil, err
		}
	}
	return &HeldKey{Key: key, PublicKey: &key.PrivateKey.PublicKey}, nil
}

// fakeHolder is a KeyHolder that gives out one key, or fails with err. It
// stands for the device of a kind once made is called; before that, its kind is
// only what it says.
type fakeHolder struct {
	kind  KeyKind
	key   *HeldKey
	ref   string
	err   error
	asked int // calls of LoginKey
}

// made returns the holder as this package makes it for a device: with a
// hardware kind set from outside. Any other holder is returned as it is.
func (h *fakeHolder) made() KeyHolder {
	if h.kind == KeyKindTPM || h.kind == KeyKindPhone {
		return newHardwareHolder(h.kind, h)
	}
	return h
}

func (h *fakeHolder) Kind() KeyKind { return h.kind }

func (h *fakeHolder) LoginKey(context.Context) (*HeldKey, string, error) {
	h.asked++
	if h.err != nil {
		return nil, "", h.err
	}
	return h.key, h.ref, nil
}

func (h *fakeHolder) RefreshKey(_ context.Context, ref string) (*HeldKey, error) {
	if h.err != nil {
		return nil, h.err
	}
	if ref != h.ref {
		return nil, &KeyUnavailableError{Kind: h.kind}
	}
	return h.key, nil
}

// TestLogin_KeyHolderFailsBeforeTheBrowserStep proves that a login whose
// holder gives no usable key ends typed, with no browser step and no token
// request, instead of going on with another key.
func TestLogin_KeyHolderFailsBeforeTheBrowserStep(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	public := &software.PrivateKey.PublicKey
	other, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	mixedKey := *other.PrivateKey
	mixedKey.PublicKey = *public
	mixed := oidc.DPoPKey{PrivateKey: &mixedKey}
	noDevice := errors.New("no device")

	for name, tc := range map[string]struct {
		holder *fakeHolder
		want   []error
		detail string // in the text of the error
	}{
		"hardware is missing": {
			holder: &fakeHolder{kind: KeyKindTPM, err: &KeyUnavailableError{Kind: KeyKindTPM, Cause: noDevice}},
			want:   []error{ErrDPoPKeyUnavailable, noDevice},
		},
		"unknown kind": {
			holder: &fakeHolder{kind: "hsm", key: &HeldKey{Key: opaqueKey{software}, PublicKey: public}},
			want:   []error{ErrUnknownDPoPKeyKind},
		},
		"no held key": {
			holder: &fakeHolder{kind: KeyKindTPM},
			want:   []error{ErrMissingDPoPKey},
		},
		"nil key": {
			holder: &fakeHolder{kind: KeyKindTPM, key: &HeldKey{Key: (*oidc.DPoPKey)(nil), PublicKey: public}},
			want:   []error{ErrMissingDPoPKey},
		},
		"nil key of another signer type": {
			holder: &fakeHolder{kind: KeyKindTPM, ref: "key-1", key: &HeldKey{Key: (*pointerKey)(nil), PublicKey: public}},
			want:   []error{ErrMissingDPoPKey},
		},
		"nil function as the key": {
			holder: &fakeHolder{kind: KeyKindTPM, ref: "key-1", key: &HeldKey{Key: funcKey(nil), PublicKey: public}},
			want:   []error{ErrMissingDPoPKey},
		},
		"tpm kind with a software key": {
			holder: &fakeHolder{kind: KeyKindTPM, ref: "key-1", key: &HeldKey{Key: software, PublicKey: public}},
			want:   []error{ErrMissingDPoPKey},
			detail: "the tpm key holder gave a software key",
		},
		"phone kind with a software key": {
			holder: &fakeHolder{kind: KeyKindPhone, ref: "key-1", key: &HeldKey{Key: software, PublicKey: public}},
			want:   []error{ErrMissingDPoPKey},
			detail: "the phone key holder gave a software key",
		},
		"tpm kind without a reference": {
			holder: &fakeHolder{kind: KeyKindTPM, key: &HeldKey{Key: opaqueKey{software}, PublicKey: public}},
			want:   []error{ErrMissingDPoPKey},
			detail: "the tpm key holder gave no reference to its key",
		},
		"phone kind without a reference": {
			holder: &fakeHolder{kind: KeyKindPhone, key: &HeldKey{Key: opaqueKey{software}, PublicKey: public}},
			want:   []error{ErrMissingDPoPKey},
			detail: "the phone key holder gave no reference to its key",
		},
		"no public key": {
			holder: &fakeHolder{kind: KeyKindPhone, key: &HeldKey{Key: opaqueKey{software}}},
			want:   []error{ErrInvalidDPoPPublicKey},
		},
		"software kind without a software key": {
			holder: &fakeHolder{kind: KeyKindSoftware, key: &HeldKey{Key: opaqueKey{software}, PublicKey: public}},
			want:   []error{ErrMissingDPoPKey},
		},
		"software key without its private key": {
			holder: &fakeHolder{kind: KeyKindSoftware, key: &HeldKey{Key: &oidc.DPoPKey{}, PublicKey: public}},
			want:   []error{ErrMissingDPoPKey},
		},
		"software key with only its public half": {
			holder: &fakeHolder{kind: KeyKindSoftware, key: &HeldKey{
				Key: &oidc.DPoPKey{PrivateKey: &ecdsa.PrivateKey{PublicKey: *public}}, PublicKey: public,
			}},
			want: []error{ErrMissingDPoPKey},
		},
		"software key and the public key of another": {
			holder: &fakeHolder{kind: KeyKindSoftware, key: &HeldKey{Key: other, PublicKey: public}},
			want:   []error{ErrDPoPKeyMismatch},
		},
		"software key whose proofs name another public key": {
			holder: &fakeHolder{kind: KeyKindSoftware, key: &HeldKey{Key: &mixed, PublicKey: &other.PrivateKey.PublicKey}},
			want:   []error{ErrDPoPKeyMismatch},
		},
		"software key that stores the public key of another": {
			holder: &fakeHolder{kind: KeyKindSoftware, key: &HeldKey{Key: &mixed, PublicKey: public}},
			want:   []error{ErrDPoPKeyMismatch},
		},
	} {
		t.Run(name, func(t *testing.T) {
			provider := awstest.NewProvider(t)
			browserSteps := 0

			result, err := Login(t.Context(), LoginOptions{
				Region:                "us-east-1",
				Callback:              oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)},
				TokenEndpointOverride: provider.TokenEndpoint(),
				Timeout:               time.Second,
				KeyHolder:             tc.holder.made(),
			}, func(string) { browserSteps++ })

			require.ErrorIs(t, err, ErrLoginFailed)
			for _, want := range tc.want {
				require.ErrorIs(t, err, want)
			}
			assert.ErrorContains(t, err, tc.detail)
			if tc.holder.err != nil {
				var unavailable *KeyUnavailableError
				require.ErrorAs(t, err, &unavailable)
				assert.Equal(t, tc.holder.kind, unavailable.Kind)
			}
			assert.Nil(t, result)
			assert.Zero(t, browserSteps)
			assert.Empty(t, provider.Requests())
		})
	}
}

// TestLogin_SoftwareKeyWithAnInvalidPublicPoint proves that a software key
// whose stored public key is no P-256 point is reported as an invalid key, and
// not as the key of another, before the browser step.
func TestLogin_SoftwareKeyWithAnInvalidPublicPoint(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)

	for name, point := range map[string]ecdsa.PublicKey{
		"no curve":         {},
		"without a point":  {Curve: elliptic.P256()},
		"only X":           {Curve: elliptic.P256(), X: big.NewInt(1)},
		"only Y":           {Curve: elliptic.P256(), Y: big.NewInt(1)},
		"not on the curve": {Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)},
	} {
		t.Run(name, func(t *testing.T) {
			private := *software.PrivateKey
			private.PublicKey = point
			provider := awstest.NewProvider(t)
			browserSteps := 0

			result, err := Login(t.Context(), LoginOptions{
				Region:                "us-east-1",
				Callback:              oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)},
				TokenEndpointOverride: provider.TokenEndpoint(),
				Timeout:               time.Second,
				KeyHolder: &fakeHolder{kind: KeyKindSoftware, key: &HeldKey{
					Key: &oidc.DPoPKey{PrivateKey: &private}, PublicKey: &software.PrivateKey.PublicKey,
				}},
			}, func(string) { browserSteps++ })

			require.ErrorIs(t, err, ErrLoginFailed)
			require.ErrorIs(t, err, ErrInvalidDPoPPublicKey)
			require.NotErrorIs(t, err, ErrDPoPKeyMismatch)
			assert.Nil(t, result)
			assert.Zero(t, browserSteps)
			assert.Empty(t, provider.Requests())
		})
	}
}

// wrappedHolder is a holder of another type around one of this package. It could
// give out any key.
type wrappedHolder struct {
	*hardwareHolder
}

// TestLogin_ClaimedHardwareKindIsRefused proves that a holder this package did
// not make cannot pass a signer off as a key in hardware: the login ends before
// a key is asked for, with no browser step and no token request.
func TestLogin_ClaimedHardwareKindIsRefused(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)

	for _, kind := range []KeyKind{KeyKindTPM, KeyKindPhone} {
		for name, claim := range map[string]func(*fakeHolder) KeyHolder{
			"by a holder of its own type":       func(h *fakeHolder) KeyHolder { return h },
			"by a type around a trusted holder": func(h *fakeHolder) KeyHolder { return wrappedHolder{newHardwareHolder(kind, h)} },
		} {
			t.Run(string(kind)+" "+name, func(t *testing.T) {
				provider := awstest.NewProvider(t)
				holder := &fakeHolder{kind: kind, ref: "key-1", key: &HeldKey{
					Key: opaqueKey{software}, PublicKey: &software.PrivateKey.PublicKey,
				}}
				browserSteps := 0

				result, err := Login(t.Context(), LoginOptions{
					Region:                "us-east-1",
					Callback:              oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)},
					TokenEndpointOverride: provider.TokenEndpoint(),
					Timeout:               time.Second,
					KeyHolder:             claim(holder),
				}, func(string) { browserSteps++ })

				require.ErrorIs(t, err, ErrLoginFailed)
				require.ErrorIs(t, err, ErrUnknownDPoPKeyKind)
				assert.ErrorContains(t, err, "only claims")
				assert.Nil(t, result)
				assert.Zero(t, holder.asked)
				assert.Zero(t, browserSteps)
				assert.Empty(t, provider.Requests())
			})
		}
	}
}

// TestLogin_NilHolderValueIsASetupError proves that a holder that is set but
// nil ends the login before the browser step, with no method of it called and
// no software key in its place.
func TestLogin_NilHolderValueIsASetupError(t *testing.T) {
	for name, holder := range map[string]KeyHolder{
		"nil pointer":                    (*fakeHolder)(nil),
		"nil map whose methods all work": mapHolder(nil),
	} {
		t.Run(name, func(t *testing.T) {
			provider := awstest.NewProvider(t)
			browserSteps := 0
			var result *LoginResult
			var err error

			require.NotPanics(t, func() {
				result, err = Login(t.Context(), LoginOptions{
					Region:                "us-east-1",
					Callback:              oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)},
					TokenEndpointOverride: provider.TokenEndpoint(),
					Timeout:               time.Second,
					KeyHolder:             holder,
				}, func(string) { browserSteps++ })
			})

			require.ErrorIs(t, err, ErrLoginFailed)
			require.ErrorIs(t, err, ErrMissingDPoPKey)
			assert.ErrorContains(t, err, "the key holder is nil")
			assert.Nil(t, result)
			assert.Zero(t, browserSteps)
			assert.Empty(t, provider.Requests())
		})
	}
}

// TestLogin_HolderKeyAndReferenceReachTheResult proves that the holder's key
// signs the exchange and the refresh, and that the result says how to find
// that key again.
func TestLogin_HolderKeyAndReferenceReachTheResult(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	public := &software.PrivateKey.PublicKey
	thumbprint, err := awstest.Thumbprint(public)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		holder  *fakeHolder
		dpopKey *oidc.DPoPKey
	}{
		"tpm": {
			holder: &fakeHolder{kind: KeyKindTPM, ref: "key-1", key: &HeldKey{Key: opaqueKey{software}, PublicKey: public}},
		},
		"phone": {
			holder: &fakeHolder{kind: KeyKindPhone, ref: "key-2", key: &HeldKey{Key: opaqueKey{software}, PublicKey: public}},
		},
		"software": {
			holder:  &fakeHolder{kind: KeyKindSoftware, ref: "key-3", key: &HeldKey{Key: software, PublicKey: public}},
			dpopKey: software,
		},
		"software without a reference": {
			holder:  &fakeHolder{kind: KeyKindSoftware, key: &HeldKey{Key: software, PublicKey: public}},
			dpopKey: software,
		},
	} {
		t.Run(name, func(t *testing.T) {
			provider := awstest.NewProvider(t)
			callback := oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)}

			result, err := Login(t.Context(), LoginOptions{
				Region:                "us-east-1",
				Callback:              callback,
				TokenEndpointOverride: provider.TokenEndpoint(),
				Timeout:               10 * time.Second,
				KeyHolder:             tc.holder.made(),
			}, func(authURL string) {
				deliverCallback(t, callback, authURL, "test-code", "")
			})
			require.NoError(t, err)
			assert.Equal(t, tc.holder.kind, result.KeyKind)
			assert.Equal(t, tc.holder.ref, result.KeyRef)
			assert.Equal(t, thumbprint, result.KeyThumbprint)
			assert.Equal(t, tc.holder.key.Key, result.Key)
			assert.Same(t, tc.dpopKey, result.DPoPKey)

			held, err := tc.holder.made().RefreshKey(t.Context(), result.KeyRef)
			require.NoError(t, err)
			client, err := NewClientWithProofKey(&ClientConfig{
				Region:                "us-east-1",
				TokenEndpointOverride: provider.TokenEndpoint(),
			}, held.Key)
			require.NoError(t, err)
			assert.Same(t, tc.dpopKey, client.GetDPoPKey())

			tokens, _, err := RefreshCredentials(t.Context(), client, result.TokenResponse.RefreshToken)
			require.NoError(t, err)
			assert.True(t, tokens.HasCredentials())
			assert.Equal(t, []string{thumbprint}, provider.Thumbprints())
		})
	}
}

// TestLogin_WithoutAHolderReportsTheSoftwareKey proves that a login without a
// holder describes its key in the same fields.
func TestLogin_WithoutAHolderReportsTheSoftwareKey(t *testing.T) {
	provider := awstest.NewProvider(t)
	callback := oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)}

	result, err := Login(t.Context(), LoginOptions{
		Region:                "us-east-1",
		Callback:              callback,
		TokenEndpointOverride: provider.TokenEndpoint(),
		Timeout:               10 * time.Second,
	}, func(authURL string) {
		deliverCallback(t, callback, authURL, "test-code", "")
	})
	require.NoError(t, err)
	require.NotNil(t, result.DPoPKey)
	assert.Equal(t, ProofKey(result.DPoPKey), result.Key)
	assert.Equal(t, KeyKindSoftware, result.KeyKind)
	assert.Empty(t, result.KeyRef)
	assert.Equal(t, []string{result.KeyThumbprint}, provider.Thumbprints())
}
