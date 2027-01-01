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

package standalone

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	testBackend = "software"
	testKey     = "standalone-key"
)

var testData = []byte("what the key signs")

// testParams are the values of the opening sites over ds. The TPM device does
// not exist, so no test reaches a TPM of the computer that runs it.
func testParams(t *testing.T, ds xkms.StorageBackend) Params {
	t.Helper()
	return Params{
		Datastore:      ds,
		DefaultBackend: testBackend,
		BackendConfigs: map[string]map[string]interface{}{
			"tpm2": {"device": filepath.Join(t.TempDir(), "no-tpm")},
		},
		KeyUseAudit: xkms.NewQRDBAuditRingBuffer(16),
	}
}

// mustOpen opens a store and closes it when the test ends.
func mustOpen(t *testing.T, params Params) *Store {
	t.Helper()
	store, err := Open(params)
	require.NoError(t, err)
	t.Cleanup(store.Close)
	return store
}

func generateKey(t *testing.T, client xkms.Client, backend string) {
	t.Helper()
	_, err := client.GenerateKey(context.Background(), &xkms.GenerateKeyRequest{
		KeyID: testKey, Backend: backend, Algorithm: "ECDSA", Curve: "P-256",
	})
	require.NoError(t, err)
}

func sign(client xkms.Client, backend string) ([]byte, error) {
	resp, err := client.Sign(context.Background(), &xkms.SignRequest{
		Backend: backend, KeyID: testKey, Data: testData, Hash: "SHA256",
	})
	if err != nil {
		return nil, err
	}
	return resp.Signature, nil
}

// requireVerifies checks a signature over testData with the key of the client.
func requireVerifies(t *testing.T, client xkms.Client, backend string, signature []byte) {
	t.Helper()
	resp, err := client.Verify(context.Background(), &xkms.VerifyRequest{
		Backend: backend, KeyID: testKey, Data: testData, Signature: signature, Hash: "SHA256",
	})
	require.NoError(t, err)
	require.True(t, resp.Valid)
}

func TestOpen_BarrierDatastoreKeepsKeysAcrossOpens(t *testing.T) {
	// The barrier is a storage backend; the sites give a view of it.
	barrier := xkms.NewStorageMemory()
	datastore, err := xkms.NewStoragePrefixBackend(barrier, "keys/")
	require.NoError(t, err)

	first := mustOpen(t, testParams(t, datastore))
	generateKey(t, first.Client(), testBackend)
	before, err := sign(first.Client(), testBackend)
	require.NoError(t, err)
	first.Close()

	second := mustOpen(t, testParams(t, datastore))
	after, err := sign(second.Client(), testBackend)
	require.NoError(t, err)
	requireVerifies(t, second.Client(), testBackend, after)
	// The signature from before the close shows that it is the same key.
	requireVerifies(t, second.Client(), testBackend, before)
}

func TestOpen_WithoutDatastoreKeepsKeysInMemory(t *testing.T) {
	first := mustOpen(t, testParams(t, nil))
	generateKey(t, first.Client(), testBackend)
	_, err := sign(first.Client(), testBackend)
	require.NoError(t, err)
	first.Close()

	second := mustOpen(t, testParams(t, nil))
	_, err = sign(second.Client(), testBackend)
	require.Error(t, err)
	keys, err := second.Client().ListKeys(context.Background(), testBackend)
	require.NoError(t, err)
	assert.Empty(t, keys.Keys)
}

func TestOpen_ReadsKeysWrittenByAutoInitialize(t *testing.T) {
	ctx := context.Background()
	datastore := xkms.NewStorageMemory()

	// The calls of the opening sites, without the opener.
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.AutoInitialize(&xkms.AutoConfig{
		Datastore:      datastore,
		DefaultBackend: testBackend,
		BackendConfigs: map[xkms.ServiceBackendType]map[string]interface{}{
			"tpm2": {"device": filepath.Join(t.TempDir(), "no-tpm")},
		},
		KeyUseAudit: xkms.NewQRDBAuditRingBuffer(16),
	}))
	service, err := xkms.Get()
	require.NoError(t, err)
	old, err := xkms.NewEmbedded(service)
	require.NoError(t, err)
	generateKey(t, old, testBackend)
	backend, err := service.LookupBackend(testBackend)
	require.NoError(t, err)
	keys, err := backend.ListKeys(ctx)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	signer, err := backend.Signer(ctx, keys[0])
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: testKey},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	require.NoError(t, err)
	written := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	require.NoError(t, old.SaveCertificate(ctx, &xkms.SaveCertificateRequest{
		Backend: testBackend, KeyID: testKey, CertificatePEM: written,
	}))
	xkms.Reset()

	store := mustOpen(t, testParams(t, datastore))
	read, err := store.Client().GetCertificate(ctx, testBackend, testKey)
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(read.CertificatePEM))
	require.NotNil(t, block)
	assert.Equal(t, der, block.Bytes)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	signature, err := sign(store.Client(), testBackend)
	require.NoError(t, err)
	public, ok := cert.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok)
	digest := sha256.Sum256(testData)
	assert.True(t, ecdsa.VerifyASN1(public, digest[:], signature), "the old key signs for the old certificate")
}

// The simulator is in the binary only with the tag tpm_simulator, which both
// CI gates of this package set. The SDK has the error value of a missing
// simulator only without the tag, so the test knows that error by its text;
// any other error fails the test.
func TestOpen_OffersEveryConfiguredBackend(t *testing.T) {
	params := testParams(t, xkms.NewStorageMemory())
	params.BackendConfigs["tpm2"] = map[string]interface{}{"use_simulator": true}

	simulator, err := xkms.OpenSimulator()
	if err != nil && strings.Contains(err.Error(), "build with -tags tpm_simulator") {
		t.Skip("needs the build tag tpm_simulator")
	}
	require.NoError(t, err)
	require.NoError(t, simulator.Close())

	store := mustOpen(t, params)
	for _, name := range []string{testBackend, "tpm2"} {
		backend, err := store.Backend(name)
		require.NoError(t, err, name)
		assert.NotNil(t, backend.KeyProvider(), name)

		generateKey(t, store.Client(), name)
		signature, err := sign(store.Client(), name)
		require.NoError(t, err, name)
		requireVerifies(t, store.Client(), name, signature)
	}
}

func TestOpen_SecondOpen(t *testing.T) {
	datastore := xkms.NewStorageMemory()
	first := mustOpen(t, testParams(t, datastore))
	generateKey(t, first.Client(), testBackend)

	second, err := Open(testParams(t, datastore))
	require.ErrorIs(t, err, ErrAlreadyOpen)
	assert.Nil(t, second)
	signature, err := sign(first.Client(), testBackend)
	require.NoError(t, err)
	requireVerifies(t, first.Client(), testBackend, signature)

	first.Close()
	third := mustOpen(t, testParams(t, datastore))
	_, err = sign(third.Client(), testBackend)
	require.NoError(t, err)
}

func TestOpen_RefusesWhileAStoreFromOutsideIsOpen(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.AutoInitialize(&xkms.AutoConfig{DefaultBackend: testBackend}))
	before, err := xkms.Get()
	require.NoError(t, err)

	_, err = Open(testParams(t, nil))
	require.ErrorIs(t, err, ErrAlreadyOpen)
	after, err := xkms.Get()
	require.NoError(t, err)
	assert.Same(t, before, after)
}

func TestOpen_OneOfManyAtOnceWins(t *testing.T) {
	const callers = 4
	params := testParams(t, nil)
	stores := make([]*Store, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() { stores[i], errs[i] = Open(params) })
	}
	wg.Wait()

	opened := 0
	for i := range callers {
		if errs[i] == nil {
			opened++
			t.Cleanup(stores[i].Close)
			continue
		}
		require.ErrorIs(t, errs[i], ErrAlreadyOpen)
	}
	assert.Equal(t, 1, opened)
}

func TestOpen_FailureLeavesNothingOpen(t *testing.T) {
	tests := []struct {
		name  string
		spoil func(*Params)
	}{
		{
			// The software backends are open when the TPM does not start.
			name:  "the default backend does not start",
			spoil: func(p *Params) { p.DefaultBackend = "tpm2" },
		},
		{
			// Every backend is open when the default is refused.
			name:  "the default is no full backend",
			spoil: func(p *Params) { p.DefaultBackend = "pkcs8" },
		},
		{
			name: "the settings name an unknown backend",
			spoil: func(p *Params) {
				p.BackendConfigs["no-such-backend"] = map[string]interface{}{"pin": "482913"}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			datastore := xkms.NewStorageMemory()
			bad := testParams(t, datastore)
			tc.spoil(&bad)

			store, err := Open(bad)
			require.ErrorIs(t, err, ErrOpenFailed)
			assert.Nil(t, store)
			assert.NotEqual(t, ErrOpenFailed.Error(), err.Error(), "the cause is in the message")
			assert.NotContains(t, err.Error(), "482913")
			_, err = xkms.Get()
			require.Error(t, err, "no service stays open")

			good := mustOpen(t, testParams(t, datastore))
			generateKey(t, good.Client(), testBackend)
			_, err = sign(good.Client(), testBackend)
			require.NoError(t, err)
		})
	}
}

// A start that fails in its last step uses up the one start that the SDK
// allows, and a further start then reports success without a service.
func TestOpen_AfterAFailedStartOutside(t *testing.T) {
	xkms.Reset()
	require.Error(t, xkms.ServiceInitialize(nil))

	store := mustOpen(t, testParams(t, nil))
	generateKey(t, store.Client(), testBackend)
}

func TestOpen_WithoutKeyUseAuditRefusesKeyUse(t *testing.T) {
	params := testParams(t, nil)
	params.KeyUseAudit = nil
	store := mustOpen(t, params)

	generateKey(t, store.Client(), testBackend)
	_, err := sign(store.Client(), testBackend)
	require.Error(t, err)
}

func TestStore_BackendAndAuthorizer(t *testing.T) {
	store := mustOpen(t, testParams(t, nil))

	backend, err := store.Backend(testBackend)
	require.NoError(t, err)
	assert.NotNil(t, backend.KeyProvider())
	_, err = store.Backend("tpm2")
	require.ErrorIs(t, err, xkms.ServiceErrBackendNotFound, "a backend that did not start")

	// Params has no authorizer, as the opening sites pass none. The result
	// must be equal to nil, because the desktop compares it.
	assert.True(t, store.Authorizer() == nil)
}

func TestStore_CloseEndsTheClientAndTheBackends(t *testing.T) {
	store := mustOpen(t, testParams(t, nil))
	generateKey(t, store.Client(), testBackend)

	store.Close()
	_, err := sign(store.Client(), testBackend)
	require.Error(t, err)
	_, err = store.Backend(testBackend)
	require.ErrorIs(t, err, xkms.ServiceErrBackendNotFound)
	_, err = xkms.Get()
	require.Error(t, err)
}

func TestStore_LateCloseLeavesTheNextStoreOpen(t *testing.T) {
	first := mustOpen(t, testParams(t, nil))
	first.Close()
	second := mustOpen(t, testParams(t, nil))
	generateKey(t, second.Client(), testBackend)

	first.Close()
	_, err := sign(second.Client(), testBackend)
	require.NoError(t, err)
}
