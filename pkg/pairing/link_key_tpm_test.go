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

//go:build tpm_simulator

package pairing

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

func TestLinkKey_HeldByTheTPM(t *testing.T) {
	// The barrier is there to show that the TPM comes first.
	store := &LinkKeyStore{TPM: enrollmentTPM(t), Barrier: xorTestBarrier{key: 0x5A}}

	for _, keyType := range []LinkKeyType{"", LinkKeyECDSAP256} {
		t.Run(string(keyType), func(t *testing.T) {
			record, err := store.Create(keyType)
			require.NoError(t, err)
			assert.Equal(t, LinkKeyHeldByTPM, record.HeldBy)
			assert.Empty(t, record.SealedKey)
			for _, blob := range []string{record.TPMPrivateBlob, record.TPMPublicBlob} {
				raw, err := base64.StdEncoding.DecodeString(blob)
				require.NoError(t, err)
				assert.NotEmpty(t, raw)
			}

			key := openTestLinkKey(t, store, record)
			assert.Equal(t, LinkKeyHeldByTPM, key.HeldBy())
			digest := sha256.Sum256([]byte("signing input"))
			signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.NoError(t, err)
			assert.True(t, ecdsa.VerifyASN1(key.Public().(*ecdsa.PublicKey), digest[:], signature))
		})
	}

	t.Run("blobs of another key", func(t *testing.T) {
		record, err := store.Create("")
		require.NoError(t, err)
		other, err := store.Create("")
		require.NoError(t, err)
		assert.NotEqual(t, record.TPMPrivateBlob, other.TPMPrivateBlob)
		record.TPMPrivateBlob, record.TPMPublicBlob = other.TPMPrivateBlob, other.TPMPublicBlob
		_, err = store.Open(record)
		require.ErrorIs(t, err, ErrLinkKeyRecordInvalid)
	})

	t.Run("no blobs", func(t *testing.T) {
		record, err := store.Create("")
		require.NoError(t, err)
		record.TPMPrivateBlob = ""
		_, err = store.Open(record)
		require.ErrorIs(t, err, ErrLinkKeyRecordInvalid)
	})

	t.Run("a type the TPM does not make", func(t *testing.T) {
		record, err := store.Create(LinkKeyEd25519)
		require.NoError(t, err)
		assert.Equal(t, LinkKeyHeldByBarrier, record.HeldBy)
	})
}

// loadedTPMKeys returns the handles of the keys in the TPM's memory.
func loadedTPMKeys(t *testing.T, tpm xkms.TrustedPlatformModule) []gotpm2.TPMHandle {
	t.Helper()
	response, err := gotpm2.GetCapability{
		Capability:    gotpm2.TPMCapHandles,
		Property:      uint32(gotpm2.TPMHTTransient) << 24,
		PropertyCount: 64,
	}.Execute(tpm.Transport())
	require.NoError(t, err)
	handles, err := response.CapabilityData.Data.Handles()
	require.NoError(t, err)
	return handles.Handle
}

func TestLinkKey_OpenLeavesNoKeyLoaded(t *testing.T) {
	tpm := enrollmentTPM(t)
	store := &LinkKeyStore{TPM: tpm}
	record, err := store.Create("")
	require.NoError(t, err)

	before := loadedTPMKeys(t, tpm)
	openTestLinkKey(t, store, record)
	assert.Equal(t, before, loadedTPMKeys(t, tpm))
}

func TestLinkKey_OpenRefusesADamagedPrivateBlob(t *testing.T) {
	tpm := enrollmentTPM(t)
	store := &LinkKeyStore{TPM: tpm}
	record, err := store.Create("")
	require.NoError(t, err)
	private, err := base64.StdEncoding.DecodeString(record.TPMPrivateBlob)
	require.NoError(t, err)
	private[len(private)-1] ^= 0x01
	record.TPMPrivateBlob = base64.StdEncoding.EncodeToString(private)

	before := loadedTPMKeys(t, tpm)
	key, err := store.Open(record)
	require.ErrorIs(t, err, ErrLinkKeyTPMLoadFailed)
	assert.Nil(t, key)
	assert.Equal(t, before, loadedTPMKeys(t, tpm))
}

func TestLinkKey_OpenRefusesAKeyOfAnotherTPM(t *testing.T) {
	// Only one simulator can be open, so each TPM has its own subtest.
	var record *LinkKeyRecord
	t.Run("the TPM that makes the key", func(t *testing.T) {
		var err error
		record, err = (&LinkKeyStore{TPM: enrollmentTPM(t)}).Create("")
		require.NoError(t, err)
		require.Equal(t, LinkKeyHeldByTPM, record.HeldBy)
	})
	t.Run("another TPM", func(t *testing.T) {
		require.NotNil(t, record)
		tpm := enrollmentTPM(t)
		before := loadedTPMKeys(t, tpm)
		key, err := (&LinkKeyStore{TPM: tpm}).Open(record)
		require.ErrorIs(t, err, ErrLinkKeyTPMLoadFailed)
		assert.Nil(t, key)
		assert.Equal(t, before, loadedTPMKeys(t, tpm))
	})
}

// timedSigner measures the signatures of a handshake.
type timedSigner struct {
	crypto.Signer
	took []time.Duration
}

func (s *timedSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	start := time.Now()
	signature, err := s.Signer.Sign(rand, digest, opts)
	s.took = append(s.took, time.Since(start))
	return signature, err
}

func TestLinkKey_TPMKeySignsAHandshake(t *testing.T) {
	desktop := &LinkKeyStore{TPM: enrollmentTPM(t)}
	record, err := desktop.Create("")
	require.NoError(t, err)
	desktopKey := openTestLinkKey(t, desktop, record)
	require.Equal(t, LinkKeyHeldByTPM, desktopKey.HeldBy())

	phone := &LinkKeyStore{Barrier: xorTestBarrier{key: 0x5A}}
	record, err = phone.Create("")
	require.NoError(t, err)
	phoneKey := openTestLinkKey(t, phone, record)

	signer := &timedSigner{Signer: desktopKey}
	desktopCert := desktopKey.TLSCertificate()
	desktopCert.PrivateKey = signer

	// Each end accepts the other by its pin only: the certificates are
	// self-signed, so the chain check is replaced and not merely left out.
	clientConfig := xkms.NewSPKIPinnedTLSConfig(phoneKey.Pin())
	clientConfig.MinVersion = tls.VersionTLS13
	clientConfig.Certificates = []tls.Certificate{desktopCert}
	serverConfig := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{phoneKey.TLSCertificate()},
		ClientAuth:       tls.RequireAnyClientCert,
		VerifyConnection: xkms.VerifySPKIPinnedConnection(desktopKey.Pin()),
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	clientEnd, serverEnd := net.Pipe()
	client, server := tls.Client(clientEnd, clientConfig), tls.Server(serverEnd, serverConfig)
	message := []byte("one message over the link")
	served := make(chan error, 1)
	go func() {
		err := server.HandshakeContext(ctx)
		if err == nil {
			_, err = server.Write(message)
		}
		served <- errors.Join(err, serverEnd.Close())
	}()

	require.NoError(t, client.HandshakeContext(ctx))
	got := make([]byte, len(message))
	_, err = io.ReadFull(client, got)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(message, got))
	require.NoError(t, <-served)
	require.NoError(t, clientEnd.Close())

	assert.Equal(t, uint16(tls.VersionTLS13), client.ConnectionState().Version)
	require.Len(t, signer.took, 1, "the TPM signs once in a handshake")
	t.Logf("the TPM signature took %s", signer.took[0])
}
