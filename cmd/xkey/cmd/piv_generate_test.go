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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/auth"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

func TestRunPivGenerate_EmptyPKCS11SOPINFromStdinIsRefused(t *testing.T) {
	withFilePIVStorage(t)
	stubStdin(t, []byte("\r\n"), nil)

	gen := newPIVGenerateCmd(t)
	gen.Flags().Bool("pkcs11-so-pin-stdin", false, "")
	require.NoError(t, setFlagForTest(t, gen.Flags(), "pkcs11-so-pin-stdin", "true"))

	err := runPivGenerate(gen, []string{string(xkms.PIVSlotAuthentication)})
	require.ErrorIs(t, err, ErrPIVPKCS11SOPINStdinEmpty)
}

func TestRunPivGenerate_UnknownBackendIsRejected(t *testing.T) {
	withFilePIVStorage(t)

	gen := newPIVGenerateCmd(t)
	gen.Flags().String("backend", "", "")
	require.NoError(t, setFlagForTest(t, gen.Flags(), "backend", "floppy"))
	var out bytes.Buffer
	gen.SetOut(&out)

	err := runPivGenerate(gen, []string{string(xkms.PIVSlotAuthentication)})
	require.ErrorIs(t, err, ErrPIVStorageCreationFailed)
	require.ErrorIs(t, err, ErrPIVInvalidBackend)
	require.Empty(t, out.String())
}

// TestRunPivGenerate_RunsUnderTheCommandContext runs the command the way
// cobra's Execute does, with a context on the command: runPivGenerate hands
// that context to xkms, which reads the caller tenant from it, and has no
// fallback of its own.
func TestRunPivGenerate_RunsUnderTheCommandContext(t *testing.T) {
	withFilePIVStorage(t)

	// callerTenant maps a context without identity, context.Background()
	// included, to the system tenant. Only a non-system tenant on the
	// command's context tells the command context from a background one.
	const tenant = "acme"
	gen := newPIVGenerateCmd(t)
	gen.SetContext(auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: tenant}))
	var out bytes.Buffer
	gen.SetOut(&out)

	slot := string(xkms.PIVSlotAuthentication)
	require.NoError(t, runPivGenerate(gen, []string{slot}))
	require.NotEmpty(t, out.String())

	cert, err := slotCertForTest(t)
	require.NoError(t, err)
	require.NotEmpty(t, cert.Subject.OrganizationalUnit)
	require.Equal(t, tenant, cert.Subject.OrganizationalUnit[0],
		"the certificate carries the tenant from the command's context")
}

// slotStateForTest returns the public key and the certificate in slot 9a.
func slotStateForTest(t *testing.T) (crypto.PublicKey, []byte) {
	t.Helper()
	signer, err := pivSlotSigner(t.Context(), PIVBackendSoftware, xkms.PIVSlotAuthentication)
	require.NoError(t, err)
	cert, err := slotCertForTest(t)
	require.NoError(t, err)
	return signer.Public(), cert.Raw
}

// regenerateForTest runs "piv generate 9a" with input as its standard input
// and flags as name and value pairs.
func regenerateForTest(t *testing.T, input io.Reader, flags ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd, out := newPIVGenerateTestCmd(t)
	var errOut bytes.Buffer
	cmd.SetErr(&errOut)
	cmd.SetIn(input)
	for i := 0; i < len(flags); i += 2 {
		require.NoError(t, setFlagForTest(t, cmd.Flags(), flags[i], flags[i+1]))
	}
	err = runPivGenerate(cmd, []string{string(xkms.PIVSlotAuthentication)})
	return out.String(), errOut.String(), err
}

// failingReader is a standard input that cannot be read.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, os.ErrClosed }

func TestRunPivGenerate_OccupiedSlot(t *testing.T) {
	for name, tc := range map[string]struct {
		input    io.Reader
		flags    []string
		replaced bool
		asked    bool
		wantErr  error
	}{
		"y":                       {input: strings.NewReader("y\n"), asked: true, replaced: true},
		"YES without a line end":  {input: strings.NewReader(" YES"), asked: true, replaced: true},
		"no":                      {input: strings.NewReader("n\n"), asked: true},
		"empty line":              {input: strings.NewReader("\n"), asked: true},
		"other word":              {input: strings.NewReader("yep\n"), asked: true},
		"end of input":            {input: strings.NewReader(""), asked: true, wantErr: ErrPIVReplaceNotConfirmed},
		"closed input":            {input: failingReader{}, asked: true, wantErr: ErrPIVReplaceNotConfirmed},
		"force":                   {input: strings.NewReader("n\n"), flags: []string{"force", "true"}, replaced: true},
		"ca-signed":               {input: strings.NewReader("y\n"), flags: []string{"output-format", "ca-signed"}, wantErr: ErrPIVCASignedUnsupported},
		"ca-signed with force":    {input: strings.NewReader(""), flags: []string{"output-format", "ca-signed", "force", "true"}, wantErr: ErrPIVCASignedUnsupported},
		"csr leaves stdout clean": {input: strings.NewReader("y\n"), flags: []string{"output-format", "public-key"}, asked: true, replaced: true},
	} {
		t.Run(name, func(t *testing.T) {
			withFilePIVStorage(t)
			_, stderr, err := regenerateForTest(t, failingReader{})
			require.NoError(t, err, "an empty slot is filled without a question")
			require.Empty(t, stderr)
			oldKey, oldCert := slotStateForTest(t)

			stdout, stderr, err := regenerateForTest(t, tc.input, tc.flags...)
			require.ErrorIs(t, err, tc.wantErr)

			if tc.replaced {
				newKey, err := pivSlotSigner(t.Context(), PIVBackendSoftware, xkms.PIVSlotAuthentication)
				require.NoError(t, err)
				require.False(t, publicKeysEqual(oldKey, newKey.Public()), "the key is replaced")
			} else {
				newKey, newCert := slotStateForTest(t)
				require.True(t, publicKeysEqual(oldKey, newKey), "the key is unchanged")
				require.Equal(t, oldCert, newCert, "the certificate is unchanged")
				require.Empty(t, stdout)
			}
			if tc.asked {
				require.Contains(t, stderr, "Key: ECDSA P-256")
				require.Contains(t, stderr, "Certificate: CN=")
				require.Contains(t, stderr, "[y/N]")
				require.NotContains(t, stdout, "[y/N]")
			} else {
				require.Empty(t, stderr)
			}
			if errors.Is(tc.wantErr, ErrPIVReplaceNotConfirmed) {
				require.ErrorContains(t, err, "--force")
			}
		})
	}
}

// A certificate without a key fills the slot too: generation replaces it.
func TestRunPivGenerate_CertificateAloneIsAsked(t *testing.T) {
	withFilePIVStorage(t)
	old := pivTestCert(t, "imported")
	storeSlotCertForTest(t, old)

	_, stderr, err := regenerateForTest(t, strings.NewReader(""))
	require.ErrorIs(t, err, ErrPIVReplaceNotConfirmed)
	require.Contains(t, stderr, "CN=imported")
	require.NotContains(t, stderr, "Key:")

	got, err := slotCertForTest(t)
	require.NoError(t, err)
	require.Equal(t, old.Raw, got.Raw)
}

// A key without its certificate, as the csr format leaves it, is asked for.
func TestRunPivGenerate_KeyAloneIsAsked(t *testing.T) {
	withFilePIVStorage(t)
	want := signCSRForTest(t, generatePIVSlotForTest(t, "csr")).PublicKey

	_, stderr, err := regenerateForTest(t, strings.NewReader(""))
	require.ErrorIs(t, err, ErrPIVReplaceNotConfirmed)
	require.Contains(t, stderr, "Key: ECDSA P-256")
	require.NotContains(t, stderr, "Certificate:")

	signer, err := pivSlotSigner(t.Context(), PIVBackendSoftware, xkms.PIVSlotAuthentication)
	require.NoError(t, err)
	require.True(t, publicKeysEqual(want, signer.Public()))
}

// A key store that cannot be read does not say that the slot is empty, and
// --force does not make it say so.
func TestRunPivGenerate_FailedLookupLeavesTheSlot(t *testing.T) {
	for _, force := range []string{"false", "true"} {
		t.Run("force="+force, func(t *testing.T) {
			withFilePIVStorage(t)
			home := os.Getenv("HOME")
			generatePIVSlotForTest(t, "csr")
			old := pivTestCert(t, "old-key")
			storeSlotCertForTest(t, old)
			breakKeyStoreForTest(t, home)

			_, stderr, err := regenerateForTest(t, strings.NewReader("y\n"), "force", force)
			var cause *os.PathError
			require.ErrorAs(t, err, &cause)
			require.NotErrorIs(t, err, ErrPIVReplaceNotConfirmed)
			require.Empty(t, stderr)

			got, err := slotCertForTest(t)
			require.NoError(t, err)
			require.Equal(t, old.Raw, got.Raw)
		})
	}
}

// addKeyForTest puts a key in xKey's key store, which does not keep the PIV slot
// of a key.
func addKeyForTest(t *testing.T, name string) *xkms.KeyAttributes {
	t.Helper()
	cmd, _ := newPIVGenerateTestCmd(t)
	require.NoError(t, ensurePIVInitialized(cmd, mustBuildPIVConfig(t, nil), discardLogger()))
	attrs := &xkms.KeyAttributes{
		CN: name, KeyType: xkms.KeyTypeSigning, StoreType: xkms.StoreSoftware,
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &xkms.ECCAttributes{Curve: elliptic.P256()},
	}
	backend, err := xkms.GetBackend(string(PIVBackendSoftware))
	require.NoError(t, err)
	_, err = backend.GenerateECDSA(t.Context(), attrs)
	require.NoError(t, err)
	return attrs
}

// signWithKeyForTest signs with a key of xKey's key store and returns its
// public key.
func signWithKeyForTest(t *testing.T, attrs *xkms.KeyAttributes) *ecdsa.PublicKey {
	t.Helper()
	backend, err := xkms.GetBackend(string(PIVBackendSoftware))
	require.NoError(t, err)
	signer, err := backend.Signer(t.Context(), attrs)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("message"))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	public, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	require.True(t, ecdsa.VerifyASN1(public, digest[:], signature))
	return public
}

// deletingToken is a fake token that deletes keys and generates none.
type deletingToken struct{ *fakePIVToken }

func (d deletingToken) KeyProvider() xkms.KeyProvider {
	return deletingTokenProvider{fakeTokenProvider{token: d.fakePIVToken}}
}

type deletingTokenProvider struct{ fakeTokenProvider }

func (deletingTokenProvider) Capabilities() xkms.Capabilities { return xkms.Capabilities{} }

func (d deletingToken) DeleteKey(_ context.Context, attrs *xkms.KeyAttributes) error {
	d.listed = slices.DeleteFunc(d.listed, func(k tokenKey) bool { return k.name == attrs.CN && k.slot == attrs.PIVSlot })
	return nil
}

func (d deletingToken) GenerateECDSA(context.Context, *xkms.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, errTokenForTest
}

// Generation deletes the keys that have the slot's key name. When one of them is
// not the key the slot holds, it is refused, and --force does not change that.
func TestRunPivGenerate_NameOfAnotherKey(t *testing.T) {
	for name, stated := range map[string]string{"states slot 9c": "9c", "states no slot": ""} {
		for _, force := range []string{"false", "true"} {
			t.Run(name+"/force="+force, func(t *testing.T) {
				withFilePIVStorage(t)
				loadedConfig.PIV.Backend = string(PIVBackendPKCS11)
				keys := []tokenKey{newTokenKeyForTest(t, "piv-9a", stated), newTokenKeyForTest(t, "login", "9a")}
				token := &fakePIVToken{listed: slices.Clone(keys), hasSlots: true}
				useTokenForTest(t, token)
				require.NoError(t, xkms.RegisterServiceBackend(string(PIVBackendPKCS11), deletingToken{token}))

				stdout, stderr, err := regenerateForTest(t, strings.NewReader("y\n"), "force", force)
				assert.ErrorIs(t, err, errPIVSlotKeyAmbiguous)
				assert.Empty(t, stdout)
				assert.Empty(t, stderr)

				digest := sha256.Sum256([]byte("message"))
				for _, key := range keys {
					signer, err := token.Signer(t.Context(), &xkms.KeyAttributes{CN: key.name, PIVSlot: key.slot})
					require.NoError(t, err, "key %s is still there", key.name)
					signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
					require.NoError(t, err)
					public, ok := key.signer.Public().(*ecdsa.PublicKey)
					require.True(t, ok)
					require.True(t, ecdsa.VerifyASN1(public, digest[:], signature), "key %s is unchanged", key.name)
				}
			})
		}
	}
}

// The slot's own key can have the name without stating the slot.
func TestRunPivGenerate_ReplacesTheNamedKeyOfTheSlot(t *testing.T) {
	withFilePIVStorage(t)
	old := signWithKeyForTest(t, addKeyForTest(t, "piv-9a"))

	_, stderr, err := regenerateForTest(t, strings.NewReader("y\n"))
	require.NoError(t, err)
	require.Contains(t, stderr, "[y/N]")
	replaced, _ := slotStateForTest(t)
	require.False(t, publicKeysEqual(old, replaced))
}

// A question that could not be shown has no answer.
func TestRunPivGenerate_QuestionNotShown(t *testing.T) {
	withFilePIVStorage(t)
	generatePIVSlotForTest(t, "self-signed")
	oldKey, oldCert := slotStateForTest(t)

	cmd, out := newPIVGenerateTestCmd(t)
	input := strings.NewReader("y\n")
	cmd.SetIn(input)
	cmd.SetErr(failingWriter{})
	err := runPivGenerate(cmd, []string{string(xkms.PIVSlotAuthentication)})
	require.ErrorIs(t, err, ErrPIVReplaceNotConfirmed)
	require.ErrorContains(t, err, "disk full")
	require.Equal(t, 2, input.Len(), "the answer is not read")
	require.Empty(t, out.String())

	newKey, newCert := slotStateForTest(t)
	require.True(t, publicKeysEqual(oldKey, newKey), "the key is unchanged")
	require.Equal(t, oldCert, newCert, "the certificate is unchanged")
}

// requireCertStoreClosedForTest checks that the certificate storage the last
// command opened does not answer any more.
func requireCertStoreClosedForTest(t *testing.T) {
	t.Helper()
	_, err := xkms.GetPIVCertificate(t.Context(), &transport.GetPIVCertificateRequest{
		Backend: string(PIVBackendSoftware),
		Slot:    string(xkms.PIVSlotAuthentication),
		Format:  "pem",
	})
	require.ErrorContains(t, err, "closed")
}

func TestRunPivGenerate_ClosesTheCertificateStorage(t *testing.T) {
	withFilePIVStorage(t)
	home := os.Getenv("HOME")

	_, _, err := regenerateForTest(t, strings.NewReader(""))
	require.NoError(t, err)
	requireCertStoreClosedForTest(t)

	_, _, err = regenerateForTest(t, strings.NewReader("n\n"))
	require.NoError(t, err)
	requireCertStoreClosedForTest(t)

	_, _, err = regenerateForTest(t, strings.NewReader(""))
	require.ErrorIs(t, err, ErrPIVReplaceNotConfirmed)
	requireCertStoreClosedForTest(t)

	breakKeyStoreForTest(t, home)
	_, _, err = regenerateForTest(t, strings.NewReader("y\n"))
	require.Error(t, err)
	requireCertStoreClosedForTest(t)
}

type closerForTest struct{ err error }

func (c closerForTest) Close() error { return c.err }

// An error of the close never hides the first error.
func TestCloseWithError(t *testing.T) {
	first, closing := errors.New("first"), errors.New("close")
	require.NoError(t, closeWithError(closerForTest{}, nil))
	require.Equal(t, first, closeWithError(closerForTest{}, first))
	require.ErrorIs(t, closeWithError(closerForTest{err: closing}, nil), closing)

	err := closeWithError(closerForTest{err: closing}, first)
	require.ErrorIs(t, err, first)
	require.ErrorIs(t, err, closing)
}

func TestRunPivGenerate_TPM2IsRefused(t *testing.T) {
	dir := withFilePIVStorage(t)
	loadedConfig.PIV.Backend = string(PIVBackendTPM2)

	stdout, stderr, err := regenerateForTest(t, strings.NewReader("y\n"), "force", "true")
	require.ErrorIs(t, err, ErrPIVTPM2KeyGeneration)
	require.Empty(t, stdout)
	require.Empty(t, stderr)
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, files, "nothing is stored")
}

// Only a token's positive word that a slot is empty lets generation go on
// without a question.
func TestLookUpPIVSlot_PKCS11(t *testing.T) {
	inSlot := newTokenKeyForTest(t, "auth", "9a")
	misnamed := newTokenKeyForTest(t, "piv-9a", "9c")
	noSlot := newTokenKeyForTest(t, "piv-9a", "")
	named := newTokenKeyForTest(t, "piv-9a", "9a")

	for name, tc := range map[string]struct {
		token   *fakePIVToken
		want    crypto.PublicKey
		wantErr error
	}{
		"listed key":                        {token: &fakePIVToken{listed: []tokenKey{inSlot}, hasSlots: true}, want: inSlot.signer.Public()},
		"unlisted key":                      {token: &fakePIVToken{unlisted: []tokenKey{inSlot}, hasSlots: true}, want: inSlot.signer.Public()},
		"empty slot":                        {token: &fakePIVToken{hasSlots: true}},
		"empty token without slots":         {token: &fakePIVToken{}},
		"key not found in an occupied slot": {token: &fakePIVToken{unlisted: []tokenKey{inSlot}, hasSlots: true, slotErr: errTokenNoKeyForTest}, wantErr: ErrPIVSlotStateUnknown},
		"token failure":                     {token: &fakePIVToken{hasSlots: true, slotErr: errTokenForTest}, wantErr: errTokenForTest},
		"keys cannot be listed":             {token: &fakePIVToken{hasSlots: true, listErr: errTokenForTest}, wantErr: errTokenForTest},
		"another slot's key has the name":   {token: &fakePIVToken{listed: []tokenKey{misnamed}, hasSlots: true}, wantErr: errPIVSlotKeyAmbiguous},
		"slot key has the name":             {token: &fakePIVToken{listed: []tokenKey{named}, hasSlots: true}, want: named.signer.Public()},
		"slot key has only the name":        {token: &fakePIVToken{listed: []tokenKey{noSlot}, hasSlots: true}, want: noSlot.signer.Public()},
		"name beside the slot key":          {token: &fakePIVToken{listed: []tokenKey{misnamed, inSlot}, hasSlots: true}, wantErr: errPIVSlotKeyAmbiguous},
		"name beside an unlisted slot key":  {token: &fakePIVToken{listed: []tokenKey{noSlot}, unlisted: []tokenKey{inSlot}, hasSlots: true}, wantErr: errPIVSlotKeyAmbiguous},
		"listed slot key cannot be reached, token without a slot model": {
			token: &fakePIVToken{listed: []tokenKey{inSlot}, slotErr: errTokenNoKeyForTest}, wantErr: errTokenForTest},
	} {
		t.Run(name, func(t *testing.T) {
			withFilePIVStorage(t)
			storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), discardLogger())
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, storage.Close()) })
			useTokenForTest(t, tc.token)

			held, err := lookUpPIVSlot(t.Context(), PIVBackendPKCS11, storage, xkms.PIVSlotAuthentication)
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.want == nil, held.empty())
			if tc.want != nil {
				require.True(t, publicKeysEqual(tc.want, held.key))
			}
		})
	}
}
